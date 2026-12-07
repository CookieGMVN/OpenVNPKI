//! Writing the incremental update: objects, and the xref table or stream.
//!
//! OVNP writes its few objects itself, byte by byte, so it knows every offset.
//! The output must pass `inspect`'s strict checks: classic entries of exactly
//! 20 bytes, direct stream lengths, plain integers in trailers.

use lopdf::{Object, ObjectId, StringFormat};
use std::io::Write as _;

/// One in-use entry of the new section: (number, generation, offset).
pub(crate) type Entry = (u32, u16, u64);

fn is_regular(b: u8) -> bool {
    (0x21..=0x7E).contains(&b) && !b"()<>[]{}/%#".contains(&b)
}

fn write_name(out: &mut Vec<u8>, name: &[u8]) {
    out.push(b'/');
    for &b in name {
        if is_regular(b) {
            out.push(b);
        } else {
            let _ = write!(out, "#{b:02X}");
        }
    }
}

fn write_real(out: &mut Vec<u8>, v: f64) {
    if !v.is_finite() {
        out.push(b'0');
        return;
    }
    // Rust prints the shortest decimal that reads back as `v`, never an exponent.
    let _ = write!(out, "{v}");
}

/// Writes a direct object. A stream gets its true `/Length` (direct).
pub(crate) fn write_object(out: &mut Vec<u8>, o: &Object) {
    match o {
        Object::Null => out.extend_from_slice(b"null"),
        Object::Boolean(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Object::Integer(i) => {
            let _ = write!(out, "{i}");
        }
        Object::Real(r) => write_real(out, *r),
        Object::Name(n) => write_name(out, n),
        Object::String(s, StringFormat::Hexadecimal) => {
            out.push(b'<');
            for b in s {
                let _ = write!(out, "{b:02X}");
            }
            out.push(b'>');
        }
        Object::String(s, StringFormat::Literal) => {
            out.push(b'(');
            for &b in s {
                match b {
                    b'\\' | b'(' | b')' => out.extend_from_slice(&[b'\\', b]),
                    b'\r' => out.extend_from_slice(b"\\r"),
                    b'\n' => out.extend_from_slice(b"\\n"),
                    _ => out.push(b),
                }
            }
            out.push(b')');
        }
        Object::Array(a) => {
            out.push(b'[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                write_object(out, item);
            }
            out.push(b']');
        }
        Object::Dictionary(d) => {
            out.extend_from_slice(b"<<");
            for (k, v) in d.iter() {
                out.push(b' ');
                write_name(out, k);
                out.push(b' ');
                write_object(out, v);
            }
            out.extend_from_slice(b" >>");
        }
        Object::Stream(s) => {
            let mut dict = s.dict.clone();
            dict.set("Length", s.content.len() as i64);
            write_object(out, &Object::Dictionary(dict));
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(&s.content);
            out.extend_from_slice(b"\nendstream");
        }
        Object::Reference((n, g)) => {
            let _ = write!(out, "{n} {g} R");
        }
    }
}

/// Writes `N G obj … endobj` and returns its xref entry.
pub(crate) fn write_indirect(out: &mut Vec<u8>, id: ObjectId, o: &Object) -> Entry {
    let at = out.len() as u64;
    let _ = writeln!(out, "{} {} obj", id.0, id.1);
    write_object(out, o);
    out.extend_from_slice(b"\nendobj\n");
    (id.0, id.1, at)
}

/// Runs of consecutive object numbers: (first, entries).
fn runs(entries: &[Entry]) -> Vec<(u32, Vec<Entry>)> {
    let mut sorted = entries.to_vec();
    sorted.sort_unstable_by_key(|e| e.0);
    let mut out: Vec<(u32, Vec<Entry>)> = Vec::new();
    for e in sorted {
        match out.last_mut() {
            Some((first, run)) if *first + run.len() as u32 == e.0 => run.push(e),
            _ => out.push((e.0, vec![e])),
        }
    }
    out
}

/// A classic `xref` section: subsections of consecutive numbers, entries of
/// exactly 20 bytes. The caller writes the trailer.
pub(crate) fn write_table(out: &mut Vec<u8>, entries: &[Entry]) {
    out.extend_from_slice(b"xref\n");
    for (first, run) in runs(entries) {
        let _ = writeln!(out, "{first} {}", run.len());
        for (_, g, off) in run {
            let _ = write!(out, "{off:010} {g:05} n\r\n");
        }
    }
}

/// Field widths of OVNP's xref streams: type, offset, generation.
pub(crate) const XREF_W: [i64; 3] = [1, 4, 2];

/// The rows (`/W [1 4 2]`, uncompressed) and `/Index` of an xref stream.
/// Offsets must fit in four bytes, which the 16 MiB input limit ensures.
pub(crate) fn xref_stream_rows(entries: &[Entry]) -> (Vec<u8>, Vec<u32>) {
    let mut data = Vec::new();
    let mut index = Vec::new();
    for (first, run) in runs(entries) {
        index.extend([first, run.len() as u32]);
        for (_, g, off) in run {
            data.push(1);
            data.extend_from_slice(&(off as u32).to_be_bytes());
            data.extend_from_slice(&g.to_be_bytes());
        }
    }
    (data, index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::{Object, StringFormat, dictionary};

    fn ser(o: &Object) -> String {
        let mut v = Vec::new();
        write_object(&mut v, o);
        String::from_utf8(v).unwrap()
    }

    #[test]
    fn writes_objects() {
        assert_eq!(ser(&Object::Null), "null");
        assert_eq!(ser(&Object::Boolean(true)), "true");
        assert_eq!(ser(&Object::Integer(-12)), "-12");
        assert_eq!(ser(&Object::Real(595.276)), "595.276");
        assert_eq!(ser(&Object::Real(2.0)), "2");
        assert_eq!(ser(&Object::Real(-0.5)), "-0.5");
        assert_eq!(ser(&Object::Real(1e-9)), "0.000000001");
        assert_eq!(ser(&Object::Real(f64::NAN)), "0");
        assert_eq!(
            ser(&Object::Name(b"A B#/(x)".to_vec())),
            "/A#20B#23#2F#28x#29"
        );
        assert_eq!(
            ser(&Object::String(
                b"a(b)\\c\r".to_vec(),
                StringFormat::Literal
            )),
            "(a\\(b\\)\\\\c\\r)"
        );
        assert_eq!(
            ser(&Object::String(vec![0, 0xAB], StringFormat::Hexadecimal)),
            "<00AB>"
        );
        assert_eq!(ser(&Object::Reference((7, 2))), "7 2 R");
        assert_eq!(
            ser(&Object::Array(vec![1.into(), Object::Name(b"X".to_vec())])),
            "[1 /X]"
        );
        let d = dictionary! { "Type" => "Annot", "Rect" => vec![0.into(), 1.into()] };
        assert_eq!(
            ser(&Object::Dictionary(d)),
            "<< /Type /Annot /Rect [0 1] >>"
        );
    }

    #[test]
    fn streams_get_their_length() {
        let mut s = lopdf::Stream::new(dictionary! { "Length" => 999 }, b"abc".to_vec());
        s.dict.set("Length", 999);
        let mut v = Vec::new();
        write_object(&mut v, &Object::Stream(s));
        assert_eq!(v, b"<< /Length 3 >>\nstream\nabc\nendstream");
    }

    #[test]
    fn table_groups_subsections() {
        let mut v = Vec::new();
        write_table(&mut v, &[(3, 0, 120), (4, 0, 5), (9, 1, 1_234_567)]);
        assert_eq!(
            String::from_utf8(v).unwrap(),
            "xref\n3 2\n0000000120 00000 n\r\n0000000005 00000 n\r\n9 1\n0001234567 00001 n\r\n"
        );
    }

    #[test]
    fn stream_entries_and_index() {
        let (data, index) = xref_stream_rows(&[(3, 0, 0x0102), (4, 0, 5), (9, 1, 7)]);
        assert_eq!(index, vec![3, 2, 9, 1]);
        assert_eq!(
            data,
            [
                1, 0, 0, 1, 2, 0, 0, //
                1, 0, 0, 0, 5, 0, 0, //
                1, 0, 0, 0, 7, 0, 1,
            ]
        );
    }
}
