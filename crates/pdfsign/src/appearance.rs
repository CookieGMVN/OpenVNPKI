//! The visible signature box: its text, layout and form XObject content.

use lopdf::{Object, ObjectId, Stream, dictionary};
use time::OffsetDateTime;

use crate::PdfError;
use crate::font::{FontObjects, Measure};
use crate::geometry::Placement;

/// Inner margin, in points.
pub(crate) const PADDING: f32 = 4.0;
/// Line spacing as a multiple of the font size.
pub(crate) const LEADING: f32 = 1.2;
const START_SIZE: f32 = 10.0;
const MIN_SIZE: f32 = 4.0;
const STEP: f32 = 0.5;

/// What the box says.
#[derive(Debug, Clone)]
pub struct BoxText {
    /// The certificate's common name.
    pub signer: String,
    /// The certificate's organisation, when it has one.
    pub org: Option<String>,
    /// Signing time, carrying the offset to show (the caller passes local time).
    pub when: OffsetDateTime,
}

/// The box's text lines, with the exact Vietnamese copy.
pub fn lines(t: &BoxText) -> Vec<String> {
    let mut v = vec![format!("Ký bởi: {}", t.signer)];
    if let Some(o) = &t.org {
        v.push(format!("Tổ chức: {o}"));
    }
    let w = t.when;
    let off = w.offset();
    let (h, m, _) = off.as_hms();
    let sign = if off.is_negative() { '-' } else { '+' };
    v.push(format!(
        "Ngày ký: {:02}/{:02}/{:04} {:02}:{:02} (UTC{sign}{:02}:{:02})",
        w.day(),
        u8::from(w.month()),
        w.year(),
        w.hour(),
        w.minute(),
        h.abs(),
        m.abs()
    ));
    v
}

/// The lines as drawn: wrapped, at a size that fits.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Layout {
    pub size: f32,
    pub lines: Vec<String>,
}

/// Wrap `text` at spaces to `max` em; a word wider than a line is broken
/// between characters.
fn wrap(m: &Measure, text: &str, max: f32) -> Result<Vec<String>, PdfError> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in text.split(' ') {
        let cand = if cur.is_empty() {
            word.to_string()
        } else {
            format!("{cur} {word}")
        };
        if m.width(&cand)? <= max {
            cur = cand;
            continue;
        }
        if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        // The word alone, broken by characters if it still does not fit.
        for c in word.chars() {
            let cand = format!("{cur}{c}");
            if m.width(&cand)? > max && !cur.is_empty() {
                out.push(std::mem::replace(&mut cur, c.to_string()));
            } else {
                cur = cand;
            }
        }
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn wrap_all(m: &Measure, src: &[String], size: f32, w: f32) -> Result<Vec<String>, PdfError> {
    let max = (w - 2.0 * PADDING) / size;
    let mut all = Vec::new();
    for l in src {
        all.extend(wrap(m, l, max)?);
    }
    Ok(all)
}

/// Start at 10 pt, shrink by 0.5 pt until it fits; at the 4 pt floor, cut
/// the last line that fits with an ellipsis.
pub(crate) fn layout(src: &[String], w: f32, h: f32) -> Result<Layout, PdfError> {
    let m = Measure::new();
    let room = h - 2.0 * PADDING;
    let mut size = START_SIZE;
    loop {
        let wrapped = wrap_all(&m, src, size, w)?;
        if wrapped.len() as f32 * size * LEADING <= room {
            return Ok(Layout {
                size,
                lines: wrapped,
            });
        }
        if size - STEP < MIN_SIZE {
            break;
        }
        size -= STEP;
    }
    let size = MIN_SIZE;
    let mut wrapped = wrap_all(&m, src, size, w)?;
    let keep = ((room / (size * LEADING)).floor() as usize)
        .max(1)
        .min(wrapped.len());
    wrapped.truncate(keep);
    let max = (w - 2.0 * PADDING) / size;
    let last = wrapped.last_mut().expect("at least one line");
    while !last.is_empty() && m.width(&format!("{last}…"))? > max {
        last.pop();
    }
    last.push('…');
    Ok(Layout {
        size,
        lines: wrapped,
    })
}

fn num(v: f32) -> Object {
    Object::Real(n(v).parse().expect("n() writes a number"))
}

/// Format a number for a content stream: no exponent, trimmed.
fn n(v: f32) -> String {
    let s = format!("{v:.3}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s.is_empty() || s == "-" {
        "0".into()
    } else {
        s.into()
    }
}

/// The appearance form's stream and its font. The resources name the font
/// `/F1` with a placeholder reference (object 0); the caller renumbers it.
pub fn form(t: &BoxText, p: &Placement) -> Result<(Stream, FontObjects), PdfError> {
    let (w, h) = (p.bbox[2], p.bbox[3]);
    let l = layout(&lines(t), w, h)?;
    let all: String = l.lines.join(" ");
    let (fonts, encode) = crate::font::subset(&all)?;
    let ascent = Measure::new().ascent();

    let mut c = String::new();
    c.push_str(&format!(
        "q\n0.3 0.3 0.3 RG\n0.75 w\n{} {} {} {} re\nS\nQ\n",
        n(0.375),
        n(0.375),
        n(w - 0.75),
        n(h - 0.75)
    ));
    c.push_str(&format!("BT\n0 g\n/F1 {} Tf\n", n(l.size)));
    let mut y = h - PADDING - l.size * ascent;
    for (i, line) in l.lines.iter().enumerate() {
        let hex: String = encode(line).iter().map(|b| format!("{b:02X}")).collect();
        // Td is relative to the previous line start.
        let dy = if i == 0 { y } else { -(l.size * LEADING) };
        let dx = if i == 0 { PADDING } else { 0.0 };
        c.push_str(&format!("{} {} Td\n<{hex}> Tj\n", n(dx), n(dy)));
        y -= l.size * LEADING;
    }
    c.push_str("ET\n");

    let dict = dictionary! {
        "Type" => "XObject",
        "Subtype" => "Form",
        "FormType" => 1,
        "BBox" => p.bbox.iter().map(|&v| num(v)).collect::<Vec<_>>(),
        "Matrix" => p.matrix.iter().map(|&v| num(v)).collect::<Vec<_>>(),
        "Resources" => dictionary! {
            "Font" => dictionary! { "F1" => Object::Reference(PLACEHOLDER) },
        },
    };
    Ok((Stream::new(dict, c.into_bytes()), fonts))
}

/// The `/F1` reference in the form's resources until the caller renumbers it.
pub const PLACEHOLDER: ObjectId = (0, 0);

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn when() -> time::OffsetDateTime {
        datetime!(2026-12-07 14:05 +07:00)
    }

    #[test]
    fn lines_exact() {
        let t = BoxText {
            signer: "NGUYỄN VĂN A".into(),
            org: Some("CÔNG TY TNHH B".into()),
            when: when(),
        };
        assert_eq!(
            lines(&t),
            [
                "Ký bởi: NGUYỄN VĂN A",
                "Tổ chức: CÔNG TY TNHH B",
                "Ngày ký: 07/12/2026 14:05 (UTC+07:00)"
            ]
        );
        let t = BoxText { org: None, ..t };
        assert_eq!(lines(&t).len(), 2);
        let t = BoxText {
            when: datetime!(2026-01-02 03:04 -03:30),
            ..t
        };
        assert_eq!(lines(&t)[1], "Ngày ký: 02/01/2026 03:04 (UTC-03:30)");
    }

    /// ToUnicode CMap back to a glyph-id -> string table.
    fn parse_cmap(s: &lopdf::Stream) -> std::collections::HashMap<u16, String> {
        let text = String::from_utf8(s.content.clone()).unwrap();
        let mut m = std::collections::HashMap::new();
        let mut in_block = false;
        for l in text.lines() {
            match l.trim() {
                "endbfchar" => in_block = false,
                t if t.ends_with("beginbfchar") => in_block = true,
                t if in_block => {
                    let mut it = t.split(['<', '>']).filter(|x| !x.trim().is_empty());
                    let g = u16::from_str_radix(it.next().unwrap(), 16).unwrap();
                    let u: Vec<u16> = it
                        .next()
                        .unwrap()
                        .as_bytes()
                        .chunks(4)
                        .map(|c| u16::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
                        .collect();
                    m.insert(g, String::from_utf16(&u).unwrap());
                }
                _ => {}
            }
        }
        m
    }

    #[test]
    fn tounicode_round_trips() {
        let s = "Ký bởi: Đặng Thị Ngọc Hưởng";
        let (fo, enc) = crate::font::subset(s).unwrap();
        let map = parse_cmap(&fo.to_unicode);
        let bytes = enc(s);
        assert_eq!(bytes.len(), 2 * s.chars().count());
        let back: String = bytes
            .chunks(2)
            .map(|c| map[&u16::from_be_bytes([c[0], c[1]])].clone())
            .collect();
        assert_eq!(back, s);
        // Decomposed input is normalised before mapping.
        let decomposed = "Ky\u{301} bo\u{31b}\u{309}i";
        assert!(crate::font::subset(decomposed).is_ok());
    }

    #[test]
    fn decomposed_equals_precomposed() {
        let (_, enc) = crate::font::subset("Đặng Ế").unwrap();
        assert_eq!(enc("Đặng Ế"), enc("Đa\u{323}\u{306}ng E\u{302}\u{301}"));
    }

    #[test]
    fn subset_is_smaller() {
        let (fo, _) = crate::font::subset("Ký bởi: Đặng Thị Ngọc Hưởng").unwrap();
        let full = include_bytes!("../../../app/assets/fonts/BeVietnamPro-Regular.ttf").len();
        let mut d = flate2::read::ZlibDecoder::new(&fo.file2.content[..]);
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut d, &mut raw).unwrap();
        assert!(
            fo.file2.content.len() * 10 < full * 3,
            "{} of {full}",
            fo.file2.content.len()
        );
        assert!(raw.len() * 10 < full * 3);
    }

    #[test]
    fn font_objects_shape() {
        let (fo, _) = crate::font::subset("Ký").unwrap();
        let name = fo
            .type0
            .get(b"BaseFont")
            .unwrap()
            .as_name()
            .unwrap()
            .to_vec();
        let name = String::from_utf8(name).unwrap();
        let (tag, rest) = name.split_once('+').unwrap();
        assert_eq!(tag.len(), 6);
        assert!(tag.bytes().all(|b| b.is_ascii_uppercase()));
        assert_eq!(rest, "BeVietnamPro-Regular");
        assert_eq!(
            fo.type0.get(b"Encoding").unwrap().as_name().unwrap(),
            b"Identity-H"
        );
        assert_eq!(
            fo.descendant.get(b"Subtype").unwrap().as_name().unwrap(),
            b"CIDFontType2"
        );
        assert_eq!(
            fo.descendant
                .get(b"CIDToGIDMap")
                .unwrap()
                .as_name()
                .unwrap(),
            b"Identity"
        );
        assert!(fo.descendant.has(b"W"));
        for k in [
            &b"Flags"[..],
            b"FontBBox",
            b"Ascent",
            b"Descent",
            b"CapHeight",
            b"ItalicAngle",
            b"StemV",
        ] {
            assert!(fo.descriptor.has(k), "{}", String::from_utf8_lossy(k));
        }
        // Same text, same tag; different text, (almost surely) different tag.
        let (fo2, _) = crate::font::subset("Ký").unwrap();
        assert_eq!(
            fo2.type0.get(b"BaseFont").unwrap(),
            fo.type0.get(b"BaseFont").unwrap()
        );
    }

    #[test]
    fn missing_glyph_is_an_error() {
        assert!(matches!(
            crate::font::subset("A \u{4e2d}"),
            Err(crate::PdfError::UnsupportedChar('\u{4e2d}'))
        ));
    }

    #[test]
    fn long_vietnamese_name_fits() {
        let name = "NGUYỄN THỊ MINH KHUÊ PHƯƠNG LIÊN HOÀNG ĐẶNG TRẦN QUỲNH NHƯ THẢO NGỌC A";
        assert_eq!(name.chars().count(), 70);
        let t = BoxText {
            signer: name.into(),
            org: None,
            when: when(),
        };
        let p = crate::geometry::place(
            &crate::ViewedBox {
                page: 1,
                x: 10.0,
                y: 10.0,
                width: 120.0,
                height: 36.0,
            },
            [0.0, 0.0, 612.0, 792.0],
            0,
        )
        .unwrap();
        let l = layout(&lines(&t), 120.0, 36.0).unwrap();
        assert!(l.size >= 4.0);
        let measure = crate::font::Measure::new();
        for line in &l.lines {
            let w = measure.width(line).unwrap() * l.size;
            assert!(w <= 120.0 - 2.0 * PADDING + 0.001, "{line}: {w}");
        }
        assert!(l.lines.len() as f32 * l.size * LEADING <= 36.0 - 2.0 * PADDING + 0.001);
        assert!(!l.lines.iter().any(|s| s.contains('…')));
        // The whole form builds, and its content is not empty.
        let (stream, _) = form(&t, &p).unwrap();
        assert!(!stream.content.is_empty());
    }

    #[test]
    fn overflow_is_cut_with_ellipsis() {
        let name = "NGUYỄN ".repeat(40);
        let l = layout(&[format!("Ký bởi: {name}")], 120.0, 36.0).unwrap();
        assert_eq!(l.size, 4.0);
        assert!(l.lines.last().unwrap().ends_with('…'));
        let measure = crate::font::Measure::new();
        for line in &l.lines {
            assert!(measure.width(line).unwrap() * l.size <= 112.001);
        }
    }

    #[test]
    fn form_stream_shape() {
        let t = BoxText {
            signer: "A".into(),
            org: None,
            when: when(),
        };
        let p = crate::geometry::place(
            &crate::ViewedBox {
                page: 1,
                x: 10.0,
                y: 10.0,
                width: 200.0,
                height: 70.0,
            },
            [0.0, 0.0, 612.0, 792.0],
            90,
        )
        .unwrap();
        let (s, fo) = form(&t, &p).unwrap();
        assert_eq!(s.dict.get(b"Subtype").unwrap().as_name().unwrap(), b"Form");
        assert_eq!(s.dict.get(b"BBox").unwrap().as_array().unwrap().len(), 4);
        assert_eq!(s.dict.get(b"Matrix").unwrap().as_array().unwrap().len(), 6);
        let c = String::from_utf8_lossy(&s.content).into_owned();
        assert!(c.contains("0.75 w") && c.contains("0.3 0.3 0.3 RG") && c.contains("/F1 "));
        assert!(fo.file2.content.len() > 100);
    }
}
