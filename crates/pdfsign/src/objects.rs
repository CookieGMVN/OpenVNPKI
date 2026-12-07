//! The work lopdf will do to load the objects, measured before it does it.
//!
//! With `strict: true`, lopdf 0.48 parses the object at every in-use xref
//! offset, copies the data of each stream it meets, and expands every object
//! stream into its members. A small file can make that work huge: objects that
//! overlap so each parse runs to the end of the file, streams whose data
//! overlap, object streams whose index lists millions of members. This pass
//! follows lopdf's grammar from the same offsets, never reads stream data
//! except to decode object streams, and charges the work to fixed budgets.
//! Our own work is bounded by the same budgets, so it is linear in the file.

use crate::decode::{self, Parms, Plan};
use crate::{MAX_DECOMPRESSED, PdfError};
use std::collections::{HashMap, HashSet};

const MIB: u64 = 1 << 20;
/// Bytes of decoded object streams in one file, all streams together.
const MAX_OBJSTM_BYTES: usize = 64 << 20;
/// Values (lopdf `Object`s, 120 bytes each) parsed from objects and members.
const MAX_VALUES: u64 = 5_000_000;
/// lopdf's `MAX_NESTING_DEPTH` and `MAX_BRACKET`.
const MAX_NESTING: usize = 100;
const MAX_BRACKET: usize = 100;
/// Entries kept from a kept array; names longer than this are never compared.
const KEEP_ITEMS: usize = 16;
const KEEP_NAME: usize = 127;
/// Keys whose values the walk needs, at the top of an object or in `/DecodeParms`.
const KEYS: [&[u8]; 9] = [
    b"Type",
    b"First",
    b"Length",
    b"Filter",
    b"DecodeParms",
    b"Predictor",
    b"Columns",
    b"Colors",
    b"BitsPerComponent",
];

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0 | 0x0C)
}

fn is_regular(b: u8) -> bool {
    !is_ws(b) && !b"()<>[]{}/%".contains(&b)
}

fn hexval(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// A parsed value, kept only as far as the walk needs it.
#[derive(Debug, Clone, PartialEq)]
enum V {
    Int(i64),
    Real(f64),
    Name(Vec<u8>),
    LongName,
    Ref(u32),
    /// The first `KEEP_ITEMS` items, and how many there were.
    Array(Vec<V>, usize),
    /// Kept keys (last one wins, as in lopdf), and whether any `/Type` was `/ObjStm`.
    Dict(Vec<(Vec<u8>, V)>, bool),
    Other,
}

impl V {
    fn get(&self, key: &[u8]) -> Option<&V> {
        match self {
            V::Dict(d, _) => d.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// A non-negative whole number, as lopdf reads a `/Length` value.
    fn length(&self) -> Option<u64> {
        match *self {
            V::Int(n) => u64::try_from(n).ok(),
            V::Real(f) if f.fract() == 0.0 && (0.0..9.2e18).contains(&f) => Some(f as u64),
            _ => None,
        }
    }

    fn int(&self) -> Option<i64> {
        match *self {
            V::Int(n) => Some(n),
            _ => None,
        }
    }
}

/// A lexer over `s` that never reads at or past `lim`.
struct Lx<'a> {
    s: &'a [u8],
    lim: usize,
    /// One past the furthest byte read.
    far: usize,
    /// A read was stopped by `lim` before the end of `s`: the budget ran out.
    cut: bool,
    /// Values parsed.
    values: u64,
}

impl<'a> Lx<'a> {
    fn new(s: &'a [u8], start: usize, budget: u64) -> Self {
        let room = usize::try_from(budget).unwrap_or(usize::MAX);
        Lx {
            s,
            lim: start.saturating_add(room).min(s.len()),
            far: start,
            cut: false,
            values: 0,
        }
    }

    fn at(&mut self, i: usize) -> Option<u8> {
        if i < self.lim {
            self.far = self.far.max(i + 1);
            Some(self.s[i])
        } else {
            if self.lim < self.s.len() {
                self.cut = true;
            }
            None
        }
    }

    fn tag(&mut self, i: usize, t: &[u8]) -> bool {
        t.iter()
            .enumerate()
            .all(|(k, b)| self.at(i + k) == Some(*b))
    }

    fn eol(&mut self, i: usize) -> Option<usize> {
        match self.at(i)? {
            b'\r' if self.at(i + 1) == Some(b'\n') => Some(i + 2),
            b'\r' | b'\n' => Some(i + 1),
            _ => None,
        }
    }

    /// lopdf `space`: white space and comments; a comment needs its end of line.
    fn space(&mut self, mut i: usize) -> usize {
        loop {
            while self.at(i).is_some_and(is_ws) {
                i += 1;
            }
            if self.at(i) != Some(b'%') {
                return i;
            }
            let mut j = i + 1;
            loop {
                match self.at(j) {
                    Some(b'\r' | b'\n') => break,
                    Some(_) => j += 1,
                    None => return i,
                }
            }
            i = self.eol(j).unwrap_or(j);
        }
    }

    /// `digit1` and its value, `None` on overflow (lopdf fails there too).
    fn digits(&mut self, mut i: usize) -> Option<(u64, usize)> {
        let start = i;
        let mut v = Some(0u64);
        while let Some(d) = self.at(i).filter(u8::is_ascii_digit) {
            v = v.and_then(|v| v.checked_mul(10)?.checked_add(u64::from(d - b'0')));
            i += 1;
        }
        if i == start {
            return None;
        }
        Some((v?, i))
    }

    fn sign(&mut self, i: usize) -> usize {
        if matches!(self.at(i), Some(b'+' | b'-')) {
            i + 1
        } else {
            i
        }
    }

    fn reference(&mut self, i: usize) -> Option<(V, usize)> {
        let (n, j) = self.digits(i)?;
        let n = u32::try_from(n).ok()?;
        let j = self.space(j);
        let (g, j) = self.digits(j)?;
        u16::try_from(g).ok()?;
        let j = self.space(j);
        (self.at(j)? == b'R').then_some((V::Ref(n), j + 1))
    }

    fn real(&mut self, i: usize) -> Option<(V, usize)> {
        let mut j = self.sign(i);
        let int_start = j;
        while self.at(j).is_some_and(|c| c.is_ascii_digit()) {
            j += 1;
        }
        let has_int = j > int_start;
        if self.at(j) != Some(b'.') {
            return None;
        }
        j += 1;
        if !has_int && !self.at(j).is_some_and(|c| c.is_ascii_digit()) {
            return None;
        }
        let frac = j;
        while self.at(j).is_some_and(|c| c == b'-' || c.is_ascii_digit()) {
            j += 1;
        }
        let text = &self.s[i..j];
        // A minus sign inside the fraction is ignored, as in lopdf.
        let value = if text[frac - i..].contains(&b'-') {
            let mut t = vec![text[0]];
            t.extend(text[1..].iter().filter(|c| **c != b'-'));
            std::str::from_utf8(&t).ok()?.parse::<f64>()
        } else {
            std::str::from_utf8(text).ok()?.parse::<f64>()
        };
        Some((V::Real(value.ok()?), j))
    }

    fn integer(&mut self, i: usize) -> Option<(V, usize)> {
        let neg = self.at(i) == Some(b'-');
        let s = self.sign(i);
        let (mag, j) = self.digits(s)?;
        let v = if neg {
            0i64.checked_sub_unsigned(mag)?
        } else {
            i64::try_from(mag).ok()?
        };
        Some((V::Int(v), j))
    }

    /// A name at `s[i] == '/'`; `#xx` is one byte, any other `#` ends the name.
    fn name(&mut self, i: usize, keep: bool) -> (V, usize) {
        let mut j = i + 1;
        let mut out = Vec::new();
        let mut long = false;
        loop {
            let b = match self.at(j) {
                Some(b'#') => match (
                    self.at(j + 1).and_then(hexval),
                    self.at(j + 2).and_then(hexval),
                ) {
                    (Some(h), Some(l)) => {
                        j += 3;
                        (h << 4) | l
                    }
                    _ => break,
                },
                Some(c) if is_regular(c) => {
                    j += 1;
                    c
                }
                _ => break,
            };
            if keep && !long {
                if out.len() == KEEP_NAME {
                    long = true;
                } else {
                    out.push(b);
                }
            }
        }
        let v = match (keep, long) {
            (false, _) => V::Other,
            (true, true) => V::LongName,
            (true, false) => V::Name(out),
        };
        (v, j)
    }

    /// A literal string at `s[i] == '('`; returns the offset after it.
    fn literal(&mut self, i: usize) -> Option<usize> {
        let mut j = i + 1;
        let mut depth = 0usize;
        loop {
            match self.at(j)? {
                b'\\' => {
                    self.at(j + 1)?;
                    j += 2;
                }
                b'(' => {
                    if depth == MAX_BRACKET {
                        return None;
                    }
                    depth += 1;
                    j += 1;
                }
                b')' => {
                    if depth == 0 {
                        return Some(j + 1);
                    }
                    depth -= 1;
                    j += 1;
                }
                _ => j += 1,
            }
        }
    }

    fn hex(&mut self, i: usize) -> Option<usize> {
        let mut j = i + 1;
        loop {
            match self.at(j)? {
                b'>' => return Some(j + 1),
                c if is_ws(c) || c.is_ascii_hexdigit() => j += 1,
                _ => return None,
            }
        }
    }

    /// lopdf `_direct_object(depth)`: a value and the space after it.
    fn value(&mut self, i: usize, depth: usize, keep: u8) -> Option<(V, usize)> {
        if depth == 0 {
            return None;
        }
        let (v, j) = self.objects(i, depth - 1, keep)?;
        Some((v, self.space(j)))
    }

    /// lopdf `_direct_objects(depth)`. Containers and names are kept while
    /// `keep > 0`; their contents get `keep - 1`.
    fn objects(&mut self, i: usize, depth: usize, keep: u8) -> Option<(V, usize)> {
        let r = match self.at(i)? {
            b'n' => self.tag(i, b"null").then_some((V::Other, i + 4)),
            b't' => self.tag(i, b"true").then_some((V::Other, i + 4)),
            b'f' => self.tag(i, b"false").then_some((V::Other, i + 5)),
            b'0'..=b'9' => self
                .reference(i)
                .or_else(|| self.real(i))
                .or_else(|| self.integer(i)),
            b'+' | b'-' | b'.' => self.real(i).or_else(|| self.integer(i)),
            b'/' => Some(self.name(i, keep > 0)),
            b'(' => self.literal(i).map(|j| (V::Other, j)),
            b'<' => match self.hex(i) {
                Some(j) => Some((V::Other, j)),
                None if self.at(i + 1) == Some(b'<') => self.dict(i, depth, keep),
                None => None,
            },
            b'[' => self.array(i, depth, keep),
            _ => None,
        };
        if r.is_some() {
            self.values += 1;
        }
        r
    }

    fn array(&mut self, i: usize, depth: usize, keep: u8) -> Option<(V, usize)> {
        let mut j = self.space(i + 1);
        let mut items = Vec::new();
        let mut n = 0;
        loop {
            // lopdf asks for an element first, which fails at depth 0 even before `]`.
            if depth == 0 {
                return None;
            }
            if self.at(j) == Some(b']') {
                break;
            }
            let (v, k) = self.value(j, depth, keep.saturating_sub(1))?;
            n += 1;
            if keep > 0 && items.len() < KEEP_ITEMS {
                items.push(v);
            }
            j = k;
        }
        let v = if keep > 0 {
            V::Array(items, n)
        } else {
            V::Other
        };
        Some((v, j + 1))
    }

    /// A dictionary at `<<`. Keys repeat freely (the last one wins, as in lopdf).
    fn dict(&mut self, i: usize, depth: usize, keep: u8) -> Option<(V, usize)> {
        let mut j = self.space(i + 2);
        let mut kept: Vec<(Vec<u8>, V)> = Vec::new();
        let mut objstm = false;
        while self.at(j) == Some(b'/') {
            let (key, a) = self.name(j, keep > 0);
            let a = self.space(a);
            let key = match key {
                V::Name(k) if KEYS.contains(&k.as_slice()) => Some(k),
                _ => None,
            };
            let child = if key.is_some() { keep - 1 } else { 0 };
            let (v, b) = self.value(a, depth, child)?;
            if let Some(k) = key {
                if k == b"Type" && v == V::Name(b"ObjStm".to_vec()) {
                    objstm = true;
                }
                match kept.iter_mut().find(|(o, _)| *o == k) {
                    Some(slot) => slot.1 = v,
                    None => kept.push((k, v)),
                }
            }
            j = b;
        }
        if !self.tag(j, b">>") {
            return None;
        }
        let v = if keep > 0 {
            V::Dict(kept, objstm)
        } else {
            V::Other
        };
        Some((v, j + 2))
    }

    /// `space opt(endobj) space`, what lopdf reads after an object.
    fn after_object(&mut self, j: usize) -> usize {
        let j = self.space(j);
        let j = if self.tag(j, b"endobj") { j + 6 } else { j };
        self.space(j)
    }

    /// lopdf `_indirect_object` at `o`, stopping at the start of stream data.
    fn indirect(&mut self, o: usize) -> Option<Obj> {
        let i = self.space(o);
        let (num, i) = self.digits(i)?;
        let num = u32::try_from(num).ok()?;
        let i = self.space(i);
        let (generation, i) = self.digits(i)?;
        u16::try_from(generation).ok()?;
        let i = self.space(i);
        if !self.tag(i, b"obj") {
            return None;
        }
        let i = self.space(i + 3);
        if self.tag(i, b"<<") {
            let (d, j) = self.dict(i, MAX_NESTING, 4)?;
            self.values += 1;
            // `space "stream" [ \t]* eol` makes it a stream.
            let k = self.space(j);
            if self.tag(k, b"stream") {
                let mut m = k + 6;
                while matches!(self.at(m), Some(b' ' | b'\t')) {
                    m += 1;
                }
                if let Some(data) = self.eol(m) {
                    return Some(Obj {
                        num,
                        val: d,
                        data: Some(data),
                    });
                }
            }
            self.after_object(j);
            return Some(Obj {
                num,
                val: d,
                data: None,
            });
        }
        let (v, j) = self.objects(i, MAX_NESTING, 1)?;
        self.after_object(j);
        Some(Obj {
            num,
            val: v,
            data: None,
        })
    }
}

struct Obj {
    num: u32,
    val: V,
    /// Where stream data starts, for a stream.
    data: Option<usize>,
}

/// What is known about one object number, from every object that answers to it.
#[derive(Default)]
struct Stat {
    /// The non-negative integers it can be (candidates for a `/Length`).
    lengths: HashSet<u64>,
    /// Some object answering to this number is not a plain integer (a stream,
    /// a reference, a real...), so it cannot serve as a `/Length`.
    not_int: bool,
    /// Bytes lopdf parses to fetch it by number, all candidates together.
    reparse: u64,
    /// Largest object-stream member with this number (lopdf clones it).
    member: u64,
}

impl Stat {
    fn add_value(&mut self, v: &V, is_stream: bool) {
        match *v {
            V::Int(n) if !is_stream => {
                if let Ok(l) = u64::try_from(n) {
                    self.lengths.insert(l);
                }
            }
            _ => self.not_int = true,
        }
    }
}

struct Stream {
    data: usize,
    /// Bytes of the object up to its data.
    head: u64,
    dict: V,
}

struct Budgets {
    /// Bytes lopdf parses.
    parse: u64,
    /// Bytes lopdf copies out of the file as stream data.
    copy: u64,
    values: u64,
    objstm_bytes: usize,
    /// Bytes lopdf parses inside decoded object streams.
    members: u64,
}

impl Budgets {
    fn take(slot: &mut u64, n: u64) -> Result<(), PdfError> {
        *slot = slot.checked_sub(n).ok_or(PdfError::TooBig)?;
        Ok(())
    }

    /// Charges what a lexer read, starting at `start`, to `slot`.
    fn charge(slot: &mut u64, values: &mut u64, lx: &Lx, start: usize) -> Result<(), PdfError> {
        if lx.cut {
            return Err(PdfError::TooBig);
        }
        Self::take(slot, (lx.far - start).max(1) as u64)?;
        Self::take(values, lx.values)
    }
}

/// Could the bytes of an object we failed to parse spell `/Type /ObjStm`?
fn could_be_objstm(region: &[u8]) -> bool {
    region.contains(&b'#') || region.windows(6).any(|w| w == b"ObjStm")
}

/// Checks the objects at every in-use offset of `normals` (object number,
/// offset), charging object-stream members to `count` (the object budget).
pub(crate) fn check(
    pdf: &[u8],
    normals: &mut Vec<(u32, u32)>,
    count: &mut u64,
) -> Result<(), PdfError> {
    let len = pdf.len();
    // lopdf also reads the first object of the file, listed or not, and
    // shrugs off a failure there.
    let mut unlisted = None;
    if let Some((num, at)) = first_object(pdf)
        && !normals.iter().any(|x| x.1 as usize == at)
    {
        normals.push((num, at as u32));
        unlisted = Some(at);
    }
    let len64 = len as u64;
    let mut b = Budgets {
        parse: 2 * len64 + MIB,
        copy: 2 * len64 + MIB,
        values: MAX_VALUES,
        objstm_bytes: MAX_OBJSTM_BYTES,
        members: MAX_OBJSTM_BYTES as u64 + MIB,
    };
    normals.sort_unstable_by_key(|&(n, o)| (o, n));
    let mut stats: HashMap<u32, Stat> = HashMap::new();
    let mut streams = Vec::new();

    let mut k = 0;
    while k < normals.len() {
        let o = normals[k].1 as usize;
        // Every entry at this offset.
        let mut e = k;
        while e < normals.len() && normals[e].1 as usize == o {
            e += 1;
        }
        let here = k..e;
        k = e;
        if o >= len {
            continue;
        }
        let next = normals.get(e).map_or(len, |x| (x.1 as usize).min(len));
        let mut lx = Lx::new(pdf, o, b.parse);
        let r = lx.indirect(o);
        Budgets::charge(&mut b.parse, &mut b.values, &lx, o)?;
        let Some(obj) = r else {
            // lopdf fails on it too, if it reads it at all; an object stream
            // we cannot read is refused, anything else is left to lopdf.
            if unlisted != Some(o) && could_be_objstm(&pdf[o..next]) {
                return Err(PdfError::BrokenXref);
            }
            continue;
        };
        let head = (lx.far - o) as u64;
        // lopdf files it under its header number; a `/Length` reference finds
        // it through an entry's number.
        let mut nums: Vec<u32> = normals[here].iter().map(|x| x.0).collect();
        nums.push(obj.num);
        nums.sort_unstable();
        nums.dedup();
        for n in nums {
            let s = stats.entry(n).or_default();
            s.add_value(&obj.val, obj.data.is_some());
            s.reparse = s.reparse.saturating_add(head);
        }
        if let Some(data) = obj.data {
            streams.push(Stream {
                data,
                head,
                dict: obj.val,
            });
        }
    }

    for s in streams
        .iter()
        .filter(|s| matches!(s.dict, V::Dict(_, true)))
    {
        object_stream(pdf, s, &mut b, &mut stats, count)?;
    }

    for s in &streams {
        let objstm = matches!(s.dict, V::Dict(_, true));
        let empty = HashSet::new();
        let direct: HashSet<u64>;
        let lengths: &HashSet<u64> = match s.dict.get(b"Length") {
            Some(V::Ref(n)) => match stats.get(n) {
                Some(st) => {
                    // One hop to a plain integer only: lopdf follows longer
                    // chains (and streams) later, by paths not charged here.
                    if st.not_int {
                        return Err(PdfError::BrokenXref);
                    }
                    Budgets::take(&mut b.parse, st.reparse.saturating_add(st.member))?;
                    &st.lengths
                }
                None => &empty,
            },
            Some(v) => {
                direct = v.length().into_iter().collect();
                &direct
            }
            None => &empty,
        };
        let room = (len - s.data) as u64;
        // Each candidate below costs at least one unit of the parse budget,
        // so walking the set here stays within that budget too.
        let copy = lengths.iter().max().map_or(0, |l| (*l).min(room));
        // An object stream is read twice when a length lives in it.
        let times = if objstm { 2 } else { 1 };
        Budgets::take(&mut b.copy, copy * times)?;
        if objstm {
            Budgets::take(&mut b.parse, s.head)?;
        }
        // After the data lopdf reads `endstream` and the space that follows.
        for &l in lengths {
            let Some(p) = usize::try_from(l).ok().and_then(|l| s.data.checked_add(l)) else {
                Budgets::take(&mut b.parse, 1)?;
                continue;
            };
            let mut lx = Lx::new(pdf, p, b.parse);
            let q = lx.eol(p).unwrap_or(p);
            if lx.tag(q, b"endstream") {
                lx.after_object(q + 9);
            }
            Budgets::charge(&mut b.parse, &mut b.values, &lx, p)?;
        }
    }
    Ok(())
}

/// The object lopdf's `read_linearization` parses: the first `N G obj` in the
/// first 1024 bytes that follows white space, by lopdf's own header test.
fn first_object(pdf: &[u8]) -> Option<(u32, usize)> {
    let window = &pdf[..pdf.len().min(1024)];
    (1..window.len()).find_map(|p| {
        let starts =
            window[p].is_ascii_digit() && matches!(window[p - 1], b' ' | b'\t' | b'\r' | b'\n');
        starts
            .then(|| lopdf_header(&pdf[p..]).map(|n| (n, p)))
            .flatten()
    })
}

/// lopdf `parse_object_header`.
fn lopdf_header(input: &[u8]) -> Option<u32> {
    fn digits(s: &[u8], cap: usize) -> Option<(&[u8], &[u8])> {
        let n = s.iter().take_while(|b| b.is_ascii_digit()).count();
        (0 < n && n <= cap).then(|| s.split_at(n))
    }
    fn spaces(s: &[u8]) -> Option<&[u8]> {
        let n = s
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        (n > 0).then(|| &s[n..])
    }
    let (num, rest) = digits(input, 10)?;
    let num: u32 = std::str::from_utf8(num).ok()?.parse().ok()?;
    let (generation, rest) = digits(spaces(rest)?, 5)?;
    std::str::from_utf8(generation).ok()?.parse::<u16>().ok()?;
    let tail = spaces(rest)?.strip_prefix(b"obj")?;
    tail.first()
        .is_none_or(|b| !b.is_ascii_alphanumeric())
        .then_some(num)
}

/// Decodes one object stream as lopdf will, counts its members into `count`,
/// and parses each member within the member budget.
fn object_stream(
    pdf: &[u8],
    s: &Stream,
    b: &mut Budgets,
    stats: &mut HashMap<u32, Stat>,
    count: &mut u64,
) -> Result<(), PdfError> {
    let names: Option<Vec<&[u8]>> = match s.dict.get(b"Filter") {
        None => None,
        Some(V::Name(n)) => Some(vec![n.as_slice()]),
        Some(V::LongName) => return Err(PdfError::BrokenXref),
        Some(V::Array(items, n)) => {
            if *n > KEEP_ITEMS || items.contains(&V::LongName) {
                return Err(PdfError::BrokenXref);
            }
            items
                .iter()
                .map(|v| match v {
                    V::Name(n) => Some(n.as_slice()),
                    _ => None,
                })
                .collect()
        }
        Some(_) => None,
    };
    let plan = decode::plan(names.as_deref(), parms(s.dict.get(b"DecodeParms")))?;
    // Only a direct length says for sure which bytes lopdf decodes.
    let end = match s.dict.get(b"Length") {
        Some(V::Int(l)) if *l >= 0 => s.data.saturating_add(*l as usize).min(pdf.len()),
        _ => return Err(PdfError::BrokenXref),
    };
    let raw = &pdf[s.data.min(end)..end];
    let cap = MAX_DECOMPRESSED.min(b.objstm_bytes);
    let content = match plan {
        Plan::Raw => raw.to_vec(),
        Plan::Flate(png) => {
            let out = decode::inflate(raw, cap);
            if out.len() > cap {
                return Err(PdfError::TooBig);
            }
            match png {
                None => out,
                Some(png) => decode::unpredict(&out, png).ok_or(PdfError::BrokenXref)?,
            }
        }
    };
    if content.len() > cap {
        return Err(PdfError::TooBig);
    }
    b.objstm_bytes -= content.len();

    // From here on, lopdf's `ObjectStream::new_with_limit`; where it fails,
    // we refuse rather than guess.
    if content.is_empty() {
        return Ok(());
    }
    let Some(first) = s
        .dict
        .get(b"First")
        .and_then(V::int)
        .and_then(|f| usize::try_from(f).ok())
    else {
        return Err(PdfError::BrokenXref);
    };
    let Some(Ok(index)) = content.get(..first).map(std::str::from_utf8) else {
        return Err(PdfError::BrokenXref);
    };
    let numbers = || {
        index
            .split(['\r', '\n'])
            .flat_map(|line| {
                line.split('%')
                    .next()
                    .unwrap_or_default()
                    .split_whitespace()
            })
            .map(|t| t.parse::<u32>().ok())
    };
    let pairs = numbers().count() / 2;
    Budgets::take(count, pairs as u64)?;
    let mut it = numbers();
    for _ in 0..pairs {
        let (Some(Some(id)), Some(Some(off))) = (it.next(), it.next()) else {
            continue;
        };
        let at = first.saturating_add(off as usize);
        if at >= content.len() {
            continue;
        }
        let mut lx = Lx::new(&content, at, b.members);
        let i = lx.space(at);
        let r = match lx.at(i) {
            Some(_) => lx.value(i, MAX_NESTING, 1),
            None => None,
        };
        Budgets::charge(&mut b.members, &mut b.values, &lx, at)?;
        if let Some((v, _)) = r {
            let st = stats.entry(id).or_default();
            st.add_value(&v, false);
            st.member = st.member.max((lx.far - at) as u64);
        }
    }
    Ok(())
}

/// `/DecodeParms` for the first filter: a dictionary, or the first item of an array.
fn parms(v: Option<&V>) -> Option<Parms> {
    let d = match v? {
        d @ V::Dict(..) => d,
        V::Array(items, _) => match items.first()? {
            d @ V::Dict(..) => d,
            _ => return None,
        },
        _ => return None,
    };
    let int = |k: &[u8]| d.get(k).and_then(V::int);
    Some(Parms {
        predictor: int(b"Predictor"),
        columns: int(b"Columns"),
        colors: int(b"Colors"),
        bits: int(b"BitsPerComponent"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &[u8]) -> Option<(V, Option<usize>, usize)> {
        let mut lx = Lx::new(s, 0, u64::MAX);
        let o = lx.indirect(0)?;
        Some((o.val, o.data, lx.far))
    }

    #[test]
    fn headers_follow_lopdf() {
        for h in [
            &b"4 0 obj << >>"[..],
            b"4 0obj<<>>",
            b"4%c\n0%c\nobj<<>>",
            b"  \n4 0 obj\r\n<<>>",
        ] {
            assert!(parse(h).is_some(), "{}", String::from_utf8_lossy(h));
        }
        for h in [
            &b"40obj <<>>"[..],
            b"4 0 ob <<>>",
            b"4 x obj <<>>",
            b"4 0 obj",
        ] {
            assert!(parse(h).is_none(), "{}", String::from_utf8_lossy(h));
        }
    }

    #[test]
    fn dictionaries_follow_lopdf() {
        let s = b"1 0 obj << /Type /XObject /Type /ObjStm /First 5 /Length 3 0 R >>\nstream\nxx";
        let (v, data, _) = parse(s).unwrap();
        assert!(matches!(v, V::Dict(_, true)));
        assert_eq!(v.get(b"Type"), Some(&V::Name(b"ObjStm".to_vec())));
        assert_eq!(v.get(b"Length"), Some(&V::Ref(3)));
        assert_eq!(data, Some(s.len() - 2));
        // Escaped names, duplicate keys, deep nesting within lopdf's 100.
        let (v, _, _) = parse(b"1 0 obj <</Ty#70e/Obj#53tm/Rect[0 0 1 1]/Rect[0 0 2 2]>>").unwrap();
        assert!(matches!(v, V::Dict(_, true)));
        let deep = format!("1 0 obj {}1{}", "<</A ".repeat(99), ">>".repeat(99));
        assert!(parse(deep.as_bytes()).is_some());
        let deeper = format!("1 0 obj {}1{}", "<</A ".repeat(101), ">>".repeat(101));
        assert!(parse(deeper.as_bytes()).is_none());
        // Strings, hex strings, comments, reals with a stray minus.
        let ok = b"1 0 obj <</A (a\\)b(c)) /B <41 4> /C %x\n 0.00-41 /D [1 0 R 2 -3 +.5]>>";
        assert!(parse(ok).is_some());
        for bad in [
            &b"1 0 obj <</A>>"[..],
            b"1 0 obj <</A 1 /B>>",
            b"1 0 obj <</A <4G>>>",
            b"1 0 obj <</A ]>>",
        ] {
            assert!(parse(bad).is_none(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn budget_cut_is_reported() {
        let s = b"1 0 obj << /A [ 1 2 3 4 5 6 7 8 9 ] >>";
        let mut lx = Lx::new(s, 0, 12);
        assert!(lx.indirect(0).is_none());
        assert!(lx.cut);
        let mut lx = Lx::new(s, 0, s.len() as u64);
        assert!(lx.indirect(0).is_some());
        assert!(!lx.cut);
    }
}
